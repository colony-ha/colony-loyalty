export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, {
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Authorization"
        }
      });
    }

    if (url.pathname === "/health" && request.method === "GET") {
      try {
        const result = await env.DB.prepare("SELECT 1 AS ok").first();
        return Response.json({
          status: "ok",
          service: "colony-loyalty-api",
          database: result?.ok === 1 ? "connected" : "unavailable"
        }, {
          headers: { "Access-Control-Allow-Origin": "*" }
        });
      } catch (error) {
        return Response.json({
          status: "error",
          service: "colony-loyalty-api",
          database: "error"
        }, {
          status: 503,
          headers: { "Access-Control-Allow-Origin": "*" }
        });
      }
    }

    return Response.json(
      { error: "Not Found" },
      { status: 404, headers: { "Access-Control-Allow-Origin": "*" } }
    );
  }
};
