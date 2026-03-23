const crypto = require('node:crypto');
const { getStore } = require('@netlify/blobs');

const headers = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Content-Type': 'application/json'
};

function buildResponse(statusCode, body) {
  return {
    statusCode,
    headers,
    body: JSON.stringify(body)
  };
}

function isValidGmail(email) {
  return typeof email === 'string' && /^[^\s@]+@gmail\.com$/i.test(email.trim());
}

function toUserName(email) {
  const local = email.split('@')[0] || 'friend';
  return local
    .replace(/[._-]+/g, ' ')
    .trim()
    .split(' ')
    .filter(Boolean)
    .map((piece) => piece.charAt(0).toUpperCase() + piece.slice(1))
    .join(' ') || 'Friend';
}

exports.handler = async function(event) {
  if (event.httpMethod === 'OPTIONS') {
    return { statusCode: 204, headers };
  }

  if (event.httpMethod !== 'POST') {
    return buildResponse(405, { error: 'Method Not Allowed' });
  }

  let payload;
  try {
    payload = JSON.parse(event.body || '{}');
  } catch {
    return buildResponse(400, { error: 'Invalid JSON body' });
  }

  const action = payload.action;
  const store = getStore('repath-auth');

  try {
    if (action === 'login') {
      const email = (payload.email || '').trim().toLowerCase();
      if (!isValidGmail(email)) {
        return buildResponse(400, { error: 'Please enter a valid Gmail address.' });
      }

      const now = new Date().toISOString();
      const sessionToken = crypto.randomUUID();
      const encodedEmail = encodeURIComponent(email);
      const userKey = `users/${encodedEmail}`;
      const sessionKey = `sessions/${sessionToken}`;

      const existingUser = await store.get(userKey, { type: 'json' });
      const userName = existingUser?.userName || toUserName(email);

      await store.setJSON(userKey, {
        email,
        userName,
        createdAt: existingUser?.createdAt || now,
        lastLoginAt: now
      });

      await store.setJSON(sessionKey, {
        email,
        userName,
        createdAt: now,
        lastSeenAt: now
      });

      return buildResponse(200, {
        ok: true,
        sessionToken,
        email,
        userName
      });
    }

    if (action === 'verify') {
      const sessionToken = payload.sessionToken;
      if (!sessionToken || typeof sessionToken !== 'string') {
        return buildResponse(400, { error: 'Missing session token' });
      }

      const session = await store.get(`sessions/${sessionToken}`, { type: 'json' });
      if (!session || !session.email) {
        return buildResponse(401, { error: 'Session not found', authenticated: false });
      }

      await store.setJSON(`sessions/${sessionToken}`, {
        ...session,
        lastSeenAt: new Date().toISOString()
      });

      return buildResponse(200, {
        ok: true,
        authenticated: true,
        email: session.email,
        userName: session.userName || toUserName(session.email)
      });
    }

    if (action === 'logout') {
      const sessionToken = payload.sessionToken;
      if (typeof sessionToken === 'string' && sessionToken) {
        await store.delete(`sessions/${sessionToken}`);
      }
      return buildResponse(200, { ok: true });
    }

    return buildResponse(400, { error: 'Unsupported action' });
  } catch (error) {
    return buildResponse(500, { error: 'Server error', detail: error.message });
  }
};
