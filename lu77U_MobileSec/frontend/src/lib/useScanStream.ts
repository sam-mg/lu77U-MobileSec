import { useCallback, useEffect, useRef, useState } from "react";
import {
  api,
  scanWsUrl,
  type LogLine,
  type ScanMeta,
  type ScanStatus,
} from "../api";

export type { LogLine };

export interface StreamState {
  status?: ScanStatus;
  progress: { percent: number; phase: string; message: string };
  /** Every log line for this scan, oldest first. Not truncated. */
  logs: LogLine[];
  /** True while the persisted history is being fetched. */
  loadingHistory: boolean;
  /**
   * Whether this scan has a log file. False when the server is not verbose.
   */
  logsPersisted: boolean;
  error?: string | null;
}

/**
 * Live scan state, with the complete log history.
 *
 * Logs come from two places and both are needed. The server keeps only a
 * bounded in-memory backlog to replay to a socket that connects mid-scan, so
 * the socket alone cannot show the start of a long scan - and shows nothing at
 * all for a scan that finished before the page was opened. The persisted log
 * file is the full record, so it is fetched once up front and the socket
 * appends to it from there.
 *
 * Nothing here caps the array. A verbose scan produces a lot of lines and the
 * whole point is to keep them; the render side is what deals with the volume.
 */
export function useScanStream(
  id: string,
  enabled: boolean,
  onTerminal: (status: ScanStatus) => void,
): StreamState & { reloadLogs: () => Promise<void> } {
  const [state, setState] = useState<StreamState>({
    progress: { percent: 0, phase: "", message: "" },
    logs: [],
    // The static demo has no logs to load, so it has no history to wait for.
    loadingHistory: !__DEMO__,
    logsPersisted: false,
  });
  const firedRef = useRef(false);
  // The page passes a fresh callback every render; the socket effect reads the
  // latest one through this ref rather than reconnecting each time it changes.
  const onTerminalRef = useRef(onTerminal);
  useEffect(() => {
    onTerminalRef.current = onTerminal;
  });
  // : Lines already held, so a socket replaying its backlog over history we
  // already fetched does not double them up.
  const seenRef = useRef<Set<string>>(new Set());

  const key = (l: LogLine) => `${l.ts} ${l.message}`;

  const loadLogs = useCallback((): Promise<void> => {
    // The static demo has no logs to load and no scan to stream them from.
    if (__DEMO__) return Promise.resolve();
    return api.getLogs(id).then(
      ({ logs, persisted }) =>
        setState((prev) => {
          const seen = new Set(logs.map(key));
          // Anything the socket delivered while this request was in flight
          // is kept, in order, after the history it is not already part of.
          const live = prev.logs.filter((l) => !seen.has(key(l)));
          live.forEach((l) => seen.add(key(l)));
          seenRef.current = seen;
          return {
            ...prev,
            logs: [...logs, ...live],
            loadingHistory: false,
            logsPersisted: persisted,
          };
        }),
      () => setState((prev) => ({ ...prev, loadingHistory: false })),
    );
  }, [id]);

  useEffect(() => {
    seenRef.current = new Set();
    void loadLogs();
  }, [loadLogs]);

  useEffect(() => {
    if (!enabled) return () => {};
    firedRef.current = false;
    const ws = new WebSocket(scanWsUrl(id));

    ws.onmessage = (e) => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(e.data);
      } catch {
        return;
      }
      // The socket carries plain network input, so its parsed JSON is narrowed
      // to a bare `{ type: string }` shape before any field on it is read - a
      // message missing even that much is dropped outright.
      if (
        typeof parsed !== "object"
        || parsed === null
        || typeof (parsed as { type?: unknown }).type !== "string"
      ) {
        return;
      }
      const ev = parsed as Record<string, unknown>;
      setState((prev) => {
        const next = { ...prev };
        if (ev.type === "meta" && ev.meta && typeof ev.meta === "object") {
          const m = ev.meta as Partial<ScanMeta>;
          if (typeof m.status === "string")
            next.status = m.status as ScanStatus;
          next.progress = {
            percent: typeof m.progress === "number" ? m.progress : 0,
            phase: typeof m.phase === "string" ? m.phase : "",
            message: "",
          };
          next.error = typeof m.error === "string" ? m.error : undefined;
        } else if (ev.type === "progress") {
          next.progress = {
            percent:
              typeof ev.percent === "number"
                ? ev.percent
                : prev.progress.percent,
            phase: typeof ev.phase === "string" ? ev.phase : "",
            message: typeof ev.message === "string" ? ev.message : "",
          };
        } else if (
          ev.type === "log"
          && typeof ev.message === "string"
          && typeof ev.ts === "string"
        ) {
          const line: LogLine = { message: ev.message, ts: ev.ts };
          const k = key(line);
          if (seenRef.current.has(k)) return prev;
          seenRef.current.add(k);
          next.logs = [...prev.logs, line];
        } else if (ev.type === "status" && typeof ev.status === "string") {
          next.status = ev.status as ScanStatus;
          if (typeof ev.error === "string") next.error = ev.error;
        }
        return next;
      });

      // "paused" and "cancelled" are resting states too - the socket has
      // nothing more to say, so flush the log tail and hand back to the page
      // (which then re-renders with streaming disabled and closes this
      // socket).
      if (
        ev.type === "status"
        && typeof ev.status === "string"
        && ["completed", "failed", "cancelled", "paused"].includes(ev.status)
      ) {
        const finalStatus = ev.status as ScanStatus;
        if (!firedRef.current) {
          firedRef.current = true;
          setTimeout(() => {
            void loadLogs();
            onTerminalRef.current(finalStatus);
          }, 250);
        }
      }
    };

    ws.onerror = () => {};
    return () => {
      try {
        ws.close();
      } catch {
        /* noop */
      }
    };
  }, [id, enabled, loadLogs]);

  return { ...state, reloadLogs: loadLogs };
}
