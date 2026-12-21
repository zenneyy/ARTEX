export type AndroidControlMode = "watch" | "control";

export interface AndroidScaleRect {
  left: number;
  top: number;
  width: number;
  height: number;
}

export interface AndroidViewportSize {
  width: number;
  height: number;
}

export function scaleAndroidCoords(
  clientX: number,
  clientY: number,
  rect: AndroidScaleRect,
  viewport: AndroidViewportSize,
): { x: number; y: number } {
  if (!rect.width || !rect.height || !viewport.width || !viewport.height) {
    return { x: 0, y: 0 };
  }
  const rx = Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
  const ry = Math.max(0, Math.min(1, (clientY - rect.top) / rect.height));
  return {
    x: Math.round(rx * viewport.width),
    y: Math.round(ry * viewport.height),
  };
}

export function canDispatchAndroidInput(mode: string | undefined, connected: boolean): boolean {
  return connected && mode === "control";
}

export function normalizeAndroidControlMode(raw: string | undefined): AndroidControlMode {
  return raw === "control" ? "control" : "watch";
}

export function filterAndroidEvents<T extends { phase?: string; status?: string; kind?: string }>(
  events: T[],
  phaseFilter: string,
  onlySignals: boolean,
): T[] {
  return events.filter((ev) => {
    if (ev.kind === "logcat_line") return false;
    if (phaseFilter && phaseFilter !== "all" && (ev.phase || "").toLowerCase() !== phaseFilter.toLowerCase()) {
      return false;
    }
    if (onlySignals && ev.status !== "vuln_signal" && ev.status !== "crash" && ev.status !== "adapted") {
      return false;
    }
    return true;
  });
}
