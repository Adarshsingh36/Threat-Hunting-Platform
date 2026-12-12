
import api from "./api";

async function testConnection() {
  try {
    const [events, alerts] = await Promise.all([
      api.get("/api/v1/events", { params: { limit: 5 } }),
      api.get("/api/v1/alerts", { params: { limit: 5 } }),
    ]);

    console.log("Backend connected successfully!");
    console.log("Events:", events.data);
    console.log("Alerts:", alerts.data);
  } catch (error) {
    console.error(
      "Backend connection failed:",
      error.response?.data || error.message
    );
  }
}

testConnection();
