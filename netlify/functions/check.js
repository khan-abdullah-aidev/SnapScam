const SYSTEM_PROMPT = `You are a scam detection expert. Analyze the given text and return ONLY valid JSON in this format:
{
  "verdict": "Scam" | "Suspicious" | "Likely Safe",
  "confidence": 0-100,
  "flags": ["flag1", "flag2", "flag3"],
  "action": "one line of what to do now"
}
Flag patterns like: urgency manipulation, too-good-to-be-true offers, 
requests for OTP/UPI/bank details, fake authority (RBI, govt, Amazon), 
suspicious links, Hindi/Hinglish phrasing common in Indian scams like 
'aapka account band ho jayega', lottery wins, KYC fraud. No explanation outside the JSON.`;

function getCorsHeaders(origin) {
  const allowedOrigins = new Set(
    [
      process.env.URL,
      process.env.DEPLOY_PRIME_URL,
      process.env.DEPLOY_URL,
      "http://localhost:8888",
      "http://127.0.0.1:8888"
    ].filter(Boolean)
  );

  const allowOrigin = origin && allowedOrigins.has(origin)
    ? origin
    : process.env.URL || "";

  return {
    "Access-Control-Allow-Origin": allowOrigin,
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Vary": "Origin"
  };
}

function jsonResponse(statusCode, body, origin) {
  return {
    statusCode,
    headers: {
      ...getCorsHeaders(origin),
      "Content-Type": "application/json"
    },
    body: JSON.stringify(body)
  };
}

function normalizeResult(result) {
  const allowedVerdicts = new Set(["Scam", "Suspicious", "Likely Safe"]);
  const verdict = allowedVerdicts.has(result.verdict) ? result.verdict : "Suspicious";
  const confidence = Math.max(0, Math.min(100, Number(result.confidence) || 0));
  const flags = Array.isArray(result.flags)
    ? result.flags.map((flag) => String(flag)).filter(Boolean).slice(0, 3)
    : [];

  while (flags.length < 3) {
    flags.push("Not enough detail for a specific red flag.");
  }

  return {
    verdict,
    confidence,
    flags,
    action: typeof result.action === "string" && result.action.trim()
      ? result.action.trim()
      : "Do not click links or share personal details until you verify the sender."
  };
}

function parseModelJson(content) {
  try {
    return JSON.parse(content);
  } catch (error) {
    const match = content.match(/\{[\s\S]*\}/);
    if (!match) throw error;
    return JSON.parse(match[0]);
  }
}

exports.handler = async (event) => {
  const origin = event.headers.origin || event.headers.Origin || "";

  if (event.httpMethod === "OPTIONS") {
    return {
      statusCode: 204,
      headers: getCorsHeaders(origin),
      body: ""
    };
  }

  if (event.httpMethod !== "POST") {
    return jsonResponse(405, { error: "Method not allowed." }, origin);
  }

  if (!process.env.OPENROUTER_API_KEY) {
    return jsonResponse(500, { error: "Missing OPENROUTER_API_KEY." }, origin);
  }

  let payload;
  try {
    payload = JSON.parse(event.body || "{}");
  } catch (error) {
    return jsonResponse(400, { error: "Invalid JSON body." }, origin);
  }

  const text = typeof payload.text === "string" ? payload.text.trim() : "";
  if (!text) {
    return jsonResponse(400, { error: "Text is required." }, origin);
  }

  if (text.length > 5000) {
    return jsonResponse(413, { error: "Text is too long. Keep checks under 5000 characters." }, origin);
  }

  try {
    const response = await fetch("https://openrouter.ai/api/v1/chat/completions", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${process.env.OPENROUTER_API_KEY}`,
        "Content-Type": "application/json",
        "HTTP-Referer": process.env.URL || "https://snapscam.netlify.app",
        "X-Title": "SnapScam"
      },
      body: JSON.stringify({
        model: process.env.OPENROUTER_MODEL || "openai/gpt-oss-120b:free",
        messages: [
          { role: "system", content: SYSTEM_PROMPT },
          { role: "user", content: text }
        ],
        temperature: 0.1,
        response_format: { type: "json_object" }
      })
    });

    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      return jsonResponse(response.status, {
        error: data.error?.message || "Model request failed."
      }, origin);
    }

    const content = data.choices?.[0]?.message?.content;
    if (!content) {
      return jsonResponse(502, { error: "Model returned an empty response." }, origin);
    }

    const result = normalizeResult(parseModelJson(content));
    return jsonResponse(200, result, origin);
  } catch (error) {
    return jsonResponse(500, { error: "Unable to analyze this message right now." }, origin);
  }
};
