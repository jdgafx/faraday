import type { TelemetrySnapshot } from '../types';

const TOKEN_KEY = 'faraday_ui_token';

/**
 * Capture the per-session 256-bit token from `/?token=<hex>` once on load,
 * store in origin-scoped sessionStorage (never cookies), and scrub from the URL.
 */
export function captureUrlToken(): void {
  try {
    const params = new URLSearchParams(window.location.search);
    const t = (params.get('token') || '').trim();
    if (t) {
      sessionStorage.setItem(TOKEN_KEY, t);
      window.history.replaceState(null, '', window.location.pathname || '/');
    }
  } catch {
    // Ignore storage restriction errors; auth gate will prompt manually.
  }
}

export function getSessionToken(): string {
  try {
    return (sessionStorage.getItem(TOKEN_KEY) || '').trim();
  } catch {
    return '';
  }
}

export function setSessionToken(token: string): void {
  try {
    sessionStorage.setItem(TOKEN_KEY, token.trim());
  } catch {
    // Ignore storage restriction errors.
  }
}

export interface ApiResult<T> {
  res: Response;
  data: T | null;
  unauthorized: boolean;
}

export async function apiFetch<T>(
  url: string,
  opts: RequestInit = {},
  onUnauthorized?: () => void
): Promise<ApiResult<T>> {
  const headers = new Headers(opts.headers || {});
  const tok = getSessionToken();
  if (tok) {
    headers.set('X-Faraday-Token', tok);
  }
  const res = await fetch(url, {
    credentials: 'omit',
    ...opts,
    headers,
  });

  if (res.status === 401) {
    onUnauthorized?.();
    return { res, data: null, unauthorized: true };
  }

  let data: T | null = null;
  try {
    data = (await res.json()) as T;
  } catch {
    data = null;
  }
  return { res, data, unauthorized: false };
}

export async function apiPost<T>(
  url: string,
  body: unknown,
  onUnauthorized?: () => void
): Promise<ApiResult<T>> {
  return apiFetch<T>(
    url,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body ?? {}),
    },
    onUnauthorized
  );
}

export type SseStatus = 'connecting' | 'live' | 'paused';

export interface SseHandle {
  stop: () => void;
}

/**
 * Connect to `/api/stream` via authenticated `fetch` + `ReadableStream`
 * (never `EventSource`, because EventSource cannot send `X-Faraday-Token`).
 */
export function startTelemetryStream(callbacks: {
  onStatus: (status: SseStatus) => void;
  onTelemetry: (telemetry: TelemetrySnapshot, selftestRunning: boolean) => void;
  onUnauthorized: () => void;
}): SseHandle {
  let stopped = false;
  let activeCtrl: AbortController | null = null;
  let retryTimer: number | null = null;

  const connect = async () => {
    if (stopped) return;
    const tok = getSessionToken();
    if (!tok) {
      callbacks.onStatus('paused');
      return;
    }
    const ctrl = new AbortController();
    activeCtrl = ctrl;
    callbacks.onStatus('connecting');

    try {
      const res = await fetch('/api/stream', {
        credentials: 'omit',
        headers: {
          'X-Faraday-Token': tok,
          Accept: 'text/event-stream',
        },
        signal: ctrl.signal,
      });

      if (res.status === 401) {
        stopped = true;
        callbacks.onUnauthorized();
        return;
      }

      if (!res.ok || !res.body) {
        throw new Error(`HTTP ${res.status}`);
      }

      callbacks.onStatus('live');
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = '';

      while (!stopped) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const frames = buf.split('\n\n');
        buf = frames.pop() || '';
        for (const frame of frames) {
          const dataLines = frame
            .split('\n')
            .filter((line) => line.startsWith('data:'))
            .map((line) => line.slice(5).trim());
          if (!dataLines.length) continue;
          try {
            const payload = JSON.parse(dataLines.join('\n')) as {
              telemetry?: TelemetrySnapshot;
              selftest_running?: boolean;
            };
            if (payload && payload.telemetry) {
              callbacks.onStatus('live');
              callbacks.onTelemetry(payload.telemetry, Boolean(payload.selftest_running));
            }
          } catch {
            // Ignore malformed SSE frame.
          }
        }
      }
    } catch {
      if (!stopped) {
        callbacks.onStatus('paused');
      }
    } finally {
      if (activeCtrl === ctrl) activeCtrl = null;
      if (!stopped) {
        retryTimer = window.setTimeout(connect, 2500);
      }
    }
  };

  void connect();

  return {
    stop() {
      stopped = true;
      if (retryTimer !== null) {
        window.clearTimeout(retryTimer);
        retryTimer = null;
      }
      try {
        activeCtrl?.abort();
      } catch {
        // Ignore abort errors.
      }
      activeCtrl = null;
    },
  };
}
