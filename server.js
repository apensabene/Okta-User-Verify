import dotenv from 'dotenv';
dotenv.config();

import express, { json } from 'express';
import helmet from 'helmet';
import { join } from 'path';
import rateLimit from 'express-rate-limit';
import { v4 as uuidv4 } from 'uuid';

const app = express();
app.use(helmet());
app.disable('x-powered-by');
app.use(json({ limit: '100kb' }));

// Configuration
const OKTA_ORG_URL = (process.env.OKTA_ORG_URL || '').replace(/\/+$/, '');
const OKTA_API_TOKEN = process.env.OKTA_API_TOKEN;
const PORT = process.env.PORT || 3000;
const HOST = process.env.HOST || 'localhost';
const FETCH_TIMEOUT = parseInt(process.env.FETCH_TIMEOUT || '10000', 10);
const POLL_TIMEOUT = parseInt(process.env.POLL_TIMEOUT || '60000', 10);
const POLL_INTERVAL = parseInt(process.env.POLL_INTERVAL || '3000', 10);

// Validate required environment variables
if (!OKTA_ORG_URL || !OKTA_API_TOKEN) {
  console.error('ERROR: OKTA_ORG_URL or OKTA_API_TOKEN not set');
  process.exit(1);
}

// Validate OKTA_ORG_URL format
try {
  new URL(OKTA_ORG_URL);
} catch {
  console.error('ERROR: OKTA_ORG_URL is not a valid URL');
  process.exit(1);
}

// Rate Limiters
const verifyPushLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: 'Too many push verification requests, please try again later'
});

const oktaLookupLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: 'Too many lookup requests, please try again later'
});

const rootPageLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false
});

/**
 * Sanitize untrusted values before writing to logs to prevent log forging/injection.
 * @param {*} value - Input value
 * @param {number} maxLen - Maximum output length
 * @returns {string}
 */
function sanitizeLogValue(value, maxLen = 256) {
  if (value === undefined || value === null) {
    return '';
  }
  const raw = typeof value === 'string' ? value : JSON.stringify(value);
  // eslint-disable-next-line no-control-regex
  return raw.replace(/[\r\n\x00-\x1F\x7F]/g, ' ').trim().slice(0, maxLen);
}

// Middleware for server-generated request correlation IDs
app.use((req, res, next) => {
  req.id = uuidv4();
  res.setHeader('X-Request-ID', req.id);
  next();
});

// Error handler middleware
const asyncHandler = (fn) => (req, res, next) => {
  Promise.resolve(fn(req, res, next)).catch(next);
};

// ============================================================================
// Utility Functions
// ============================================================================

function parseJsonResponse(text) {
  try {
    return text ? JSON.parse(text) : {};
  } catch {
    return { raw: text };
  }
}

async function fetchWithTimeout(url, options = {}, timeoutMs = FETCH_TIMEOUT) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

  try {
    return await fetch(url, {
      ...options,
      signal: controller.signal
    });
  } finally {
    clearTimeout(timeoutId);
  }
}

async function oktaRequest(pathFragment, options = {}) {
  const url = `${OKTA_ORG_URL}${pathFragment}`;

  try {
    const resp = await fetchWithTimeout(url, {
      ...options,
      headers: {
        Authorization: `SSWS ${OKTA_API_TOKEN}`,
        Accept: 'application/json',
        'Content-Type': 'application/json',
        ...(options.headers || {})
      }
    });

    const text = await resp.text();
    const data = parseJsonResponse(text);

    if (!resp.ok) {
      const error = new Error(`OKTA_API_ERROR ${resp.status}`);
      error.status = resp.status;
      error.code = `OKTA_API_ERROR_${resp.status}`;
      error.path = pathFragment;
      error.response = data;
      throw error;
    }

    return data;
  } catch (err) {
    if (err.name === 'AbortError') {
      const timeoutError = new Error(`OKTA_TIMEOUT: Request to ${pathFragment} timed out after ${FETCH_TIMEOUT}ms`);
      timeoutError.code = 'OKTA_TIMEOUT';
      timeoutError.originalError = err;
      throw timeoutError;
    }
    if (!err.code) {
      err.code = 'OKTA_REQUEST_FAILED';
    }
    throw err;
  }
}

async function findUserByLogin(login) {
  if (!login || typeof login !== 'string' || login.length === 0) {
    const error = new Error('INVALID_LOGIN: Login must be a non-empty string');
    error.code = 'INVALID_LOGIN';
    throw error;
  }

  const search = `profile.login eq "${login.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
  const users = await oktaRequest(`/api/v1/users?search=${encodeURIComponent(search)}`);

  if (!Array.isArray(users) || users.length === 0) {
    const error = new Error('USER_NOT_FOUND');
    error.code = 'USER_NOT_FOUND';
    throw error;
  }

  if (users.length > 1) {
    const exact = users.find(
      u => (u.profile?.login || '').toLowerCase() === login.toLowerCase()
    );
    if (!exact) {
      const error = new Error('AMBIGUOUS_USER_MATCH');
      error.code = 'AMBIGUOUS_USER_MATCH';
      throw error;
    }
    return exact;
  }

  return users[0];
}

async function getActivePushFactor(userId) {
  const factors = await oktaRequest(`/api/v1/users/${encodeURIComponent(userId)}/factors`);

  if (!Array.isArray(factors)) {
    const error = new Error('INVALID_FACTORS_RESPONSE: Expected array of factors');
    error.code = 'INVALID_FACTORS_RESPONSE';
    throw error;
  }

  const pushFactors = factors.filter(
    f =>
      f.factorType === 'push' &&
      f.provider === 'OKTA' &&
      f.status === 'ACTIVE'
  );

  if (pushFactors.length === 0) {
    const error = new Error('NO_ACTIVE_PUSH_FACTOR');
    error.code = 'NO_ACTIVE_PUSH_FACTOR';
    throw error;
  }

  return pushFactors[0];
}

async function startPushVerification(userId, factorId) {
  const verifyPath = `/api/v1/users/${encodeURIComponent(userId)}/factors/${encodeURIComponent(factorId)}/verify`;
  const data = await oktaRequest(verifyPath, {
    method: 'POST',
    body: JSON.stringify({})
  });

  const pollLink = data?._links?.poll?.href;
  if (!pollLink) {
    const error = new Error('NO_POLL_LINK: Okta did not return a poll link for verification');
    error.code = 'NO_POLL_LINK';
    error.response = data;
    throw error;
  }

  return { initial: data, pollLink };
}

async function pollPushResult(pollLink, timeoutMs = POLL_TIMEOUT, pollIntervalMs = POLL_INTERVAL) {
  const started = Date.now();

  while (Date.now() - started < timeoutMs) {
    try {
      const resp = await fetchWithTimeout(pollLink, {
        headers: {
          Authorization: `SSWS ${OKTA_API_TOKEN}`,
          Accept: 'application/json'
        }
      });

      const text = await resp.text();
      const data = parseJsonResponse(text);

      if (!resp.ok) {
        const error = new Error(`POLL_FAILED ${resp.status}`);
        error.code = `POLL_FAILED_${resp.status}`;
        throw error;
      }

      const factorResult = String(data.factorResult || '').toUpperCase();
      const status = String(data.status || '').toUpperCase();

      if (factorResult === 'SUCCESS' || factorResult === 'PASS') {
        return { status: 'verified', raw: data };
      }

      if (
        factorResult === 'REJECTED' ||
        factorResult === 'FAILED' ||
        factorResult === 'DENIED' ||
        status === 'TIMEOUT'
      ) {
        return { status: 'failed', raw: data };
      }

      if (factorResult === 'WAITING' || status === 'MFA_CHALLENGE' || !factorResult) {
        await new Promise(resolve => setTimeout(resolve, pollIntervalMs));
        continue;
      }

      return { status: 'unknown', raw: data };
    } catch (err) {
      if (err.name === 'AbortError') {
        await new Promise(resolve => setTimeout(resolve, pollIntervalMs));
        continue;
      }
      throw err;
    }
  }

  return { status: 'timeout' };
}

// ============================================================================
// Routes
// ============================================================================

app.get('/', rootPageLimiter, (req, res) => {
  res.sendFile(join(__dirname, 'public.html'));
});

app.get('/health', (req, res) => {
  res.json({ status: 'ok', requestId: req.id });
});

app.get('/okta-user', oktaLookupLimiter, asyncHandler(async (req, res) => {
  const login = typeof req.query.login === 'string' ? req.query.login.trim() : '';

  if (!login) {
    return res.status(400).json({
      error: 'login query param is required',
      requestId: req.id
    });
  }

  try {
    const user = await findUserByLogin(login);
    res.json({ user, requestId: req.id });
  } catch (err) {
    const code = err.code || 'UNKNOWN_ERROR';

    if (code === 'USER_NOT_FOUND') {
      return res.status(404).json({
        error: 'User not found',
        requestId: req.id
      });
    }

    if (code === 'AMBIGUOUS_USER_MATCH') {
      return res.status(409).json({
        error: 'Ambiguous user match',
        requestId: req.id
      });
    }

    console.error('[%s] User lookup error: %s', req.id, sanitizeLogValue(code, 64));
    res.status(500).json({
      error: 'Error looking up user',
      details: err.message,
      requestId: req.id
    });
  }
}));

app.get('/okta-factors', oktaLookupLimiter, asyncHandler(async (req, res) => {
  const login = typeof req.query.login === 'string' ? req.query.login.trim() : '';

  if (!login) {
    return res.status(400).json({
      error: 'login query param is required',
      requestId: req.id
    });
  }

  try {
    const user = await findUserByLogin(login);
    const factors = await oktaRequest(`/api/v1/users/${encodeURIComponent(user.id)}/factors`);

    res.json({
      userId: user.id,
      login: user.profile?.login,
      factors: factors.map(f => ({
        id: f.id,
        factorType: f.factorType,
        provider: f.provider,
        status: f.status
      })),
      requestId: req.id
    });
  } catch (err) {
    const code = err.code || 'UNKNOWN_ERROR';
    console.error('[%s] Factors lookup error: %s', req.id, sanitizeLogValue(code, 64));
    res.status(500).json({
      error: 'Error retrieving factors',
      details: err.message,
      requestId: req.id
    });
  }
}));

app.post('/verify/push', verifyPushLimiter, asyncHandler(async (req, res) => {
  const login = typeof req.body?.login === 'string' ? req.body.login.trim() : '';
  const agent = sanitizeLogValue(req.headers['x-agent-id'], 128) || 'unknown';
  const caseId = sanitizeLogValue(req.body?.caseId, 128) || 'none';
  const reason = sanitizeLogValue(req.body?.reason, 256) || 'unspecified';

  if (!login) {
    return res.status(400).json({
      status: 'failed',
      error: 'login is required',
      requestId: req.id
    });
  }

  try {
    const user = await findUserByLogin(login);
    const pushFactor = await getActivePushFactor(user.id);
    const { initial, pollLink } = await startPushVerification(user.id, pushFactor.id);
    const result = await pollPushResult(pollLink);

    const logEntry = {
      event: 'PUSH_VERIFY',
      requestId: req.id,
      agent,
      caseId,
      reason,
      login: sanitizeLogValue(login, 256),
      userId: user.id,
      factorId: pushFactor.id,
      result: result.status,
      initialFactorResult: initial.factorResult || null,
      timestamp: new Date().toISOString()
    };

    console.log(JSON.stringify(logEntry));

    if (result.status === 'verified') {
      return res.json({ status: 'verified', requestId: req.id });
    }

    if (result.status === 'failed') {
      return res.json({
        status: 'failed',
        details: result.raw || null,
        requestId: req.id
      });
    }

    if (result.status === 'timeout') {
      return res.json({
        status: 'timeout',
        requestId: req.id
      });
    }

    return res.status(502).json({
      status: 'failed',
      error: 'Unexpected push verification state',
      details: result.raw || null,
      requestId: req.id
    });
  } catch (err) {
    const code = err.code || 'UNKNOWN_ERROR';
    console.error('[%s] Push verification error: %s', req.id, sanitizeLogValue(code, 64));

    if (code === 'USER_NOT_FOUND') {
      return res.status(404).json({
        status: 'failed',
        error: 'User not found',
        requestId: req.id
      });
    }

    if (code === 'AMBIGUOUS_USER_MATCH') {
      return res.status(409).json({
        status: 'failed',
        error: 'Ambiguous user match',
        requestId: req.id
      });
    }

    if (code === 'NO_ACTIVE_PUSH_FACTOR') {
      return res.status(400).json({
        status: 'failed',
        error: 'User has no active Okta Verify push factor',
        requestId: req.id
      });
    }

    return res.status(500).json({
      status: 'failed',
      error: 'Error during push verification',
      details: err.message,
      requestId: req.id
    });
  }
}));

// Global error handler middleware
app.use((err, req, res, next) => {
  const safeReqId = req?.id || uuidv4();
  const safeCode = sanitizeLogValue(err?.code || 'INTERNAL_ERROR', 64);
  console.error('[%s] Unhandled error: %s', safeReqId, safeCode);

  res.status(err?.status || 500).json({
    error: 'Internal server error',
    details: process.env.NODE_ENV === 'development' ? err?.message : undefined,
    requestId: safeReqId
  });
});

// ============================================================================
// Server startup
// ============================================================================

const server = app.listen(PORT, HOST, () => {
  console.log(`Okta User Verify backend listening on http://${HOST}:${PORT}`);
});

const gracefulShutdown = (signal) => {
  console.log(`${signal} received, shutting down gracefully...`);

  server.close(() => {
    console.log('Server closed');
    process.exit(0);
  });

  setTimeout(() => {
    console.error('Forced shutdown after timeout');
    process.exit(1);
  }, 10000);
};

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));

process.on('uncaughtException', (err) => {
  console.error('Uncaught Exception:', sanitizeLogValue(err?.code || err?.message || 'UNCAUGHT_EXCEPTION', 128));
  process.exit(1);
});

process.on('unhandledRejection', (reason) => {
  const detail = reason instanceof Error ? (reason.code || reason.message) : reason;
  console.error('Unhandled Rejection:', sanitizeLogValue(detail || 'UNHANDLED_REJECTION', 128));
  process.exit(1);
});