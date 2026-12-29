export type ComputerControlMode = "watching" | "take_control";

export interface ComputerScaleRect {
  left: number;
  top: number;
  width: number;
  height: number;
}

export interface ComputerViewportSize {
  width: number;
  height: number;
}

/**
 * Maps client CSS pointer coordinates inside the rendered canvas/image element
 * into exact CDP viewport coordinates, clamped safely to viewport bounds.
 */
export function scaleComputerCoords(
  clientX: number,
  clientY: number,
  rect: ComputerScaleRect,
  viewport: ComputerViewportSize,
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

/**
 * Converts an HTTP(S) base + API path into a WebSocket URL (ws:/wss:), respecting
 * same-origin reverse-proxy deploys and dev :8787 direct backend bypass.
 */
export function buildComputerWSUrl(
  path: string,
  loc?: { protocol: string; hostname: string; host: string; origin: string },
  sseBaseOverride?: string,
): { url: string; crossOrigin: boolean } {
  const apiPath = path.startsWith("/api") ? path : `/api${path.startsWith("/") ? "" : "/"}${path}`;
  if (sseBaseOverride !== undefined && sseBaseOverride !== "") {
    const cleanBase = sseBaseOverride.replace(/\/+$/, "");
    const wsBase = cleanBase.replace(/^http(s?):/i, "ws$1:");
    let originMatch = false;
    if (loc) {
      try {
        originMatch = new URL(cleanBase, loc.origin).origin === loc.origin;
      } catch {
        originMatch = false;
      }
    }
    return { url: `${wsBase}${apiPath}`, crossOrigin: !originMatch };
  }
  if (!loc) {
    return { url: apiPath, crossOrigin: false };
  }
  const wsProto = loc.protocol === "https:" ? "wss:" : "ws:";
  return { url: `${wsProto}//${loc.host}${apiPath}`, crossOrigin: false };
}

export function canDispatchComputerInput(mode: string | undefined, connected: boolean): boolean {
  return connected && mode === "take_control";
}

export function normalizeComputerMode(raw: string | undefined): ComputerControlMode {
  return raw === "take_control" ? "take_control" : "watching";
}
