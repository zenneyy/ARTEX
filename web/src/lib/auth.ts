const LEGACY_TOKEN_KEY = "artex_token";
const USER_META_KEY = "artex_user_meta";
export const AUTH_CHANGED_EVENT = "artex:auth-changed";

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

function notifyAuthChanged(): void {
  if (typeof window === "undefined") return;
  if (typeof window.dispatchEvent === "function" && typeof CustomEvent === "function") {
    window.dispatchEvent(new CustomEvent(AUTH_CHANGED_EVENT));
  }
}

function purgeLegacyClientTokens(): void {
  if (typeof window === "undefined") return;
  try {
    localStorage.removeItem(LEGACY_TOKEN_KEY);
    // Use Cookie Store API when present; fall back cleanly on legacy browsers.
    const cs = (window as Window & { cookieStore?: { delete?: (name: string) => Promise<void> } }).cookieStore;
    if (cs?.delete) {
      void cs.delete(LEGACY_TOKEN_KEY).catch(() => undefined);
    } else {
      // biome-ignore lint/suspicious/noDocumentCookie: legacy browser fallback to expire pre-migration JWT cookie
      document.cookie = `${LEGACY_TOKEN_KEY}=; path=/; max-age=0`;
    }
  } catch {
    // Ignore storage access errors in locked-down browser contexts.
  }
}

function buildUser(username: string, extra?: Partial<CurrentUser>): CurrentUser {
  const clean = (username || "ARTEX").trim() || "ARTEX";
  return {
    id: extra?.id?.trim() || "1",
    name: extra?.name?.trim() || clean,
    username: clean,
    email: extra?.email ?? "",
    avatar: extra?.avatar ?? "",
    role: extra?.role?.trim() || "operator",
  };
}

export const auth = {
  /**
   * Raw JWT credentials live exclusively in the backend-issued HttpOnly
   * `artex_session` cookie and are never persisted to localStorage or JS cookies.
   */
  getToken(): string | null {
    purgeLegacyClientTokens();
    return null;
  },

  markAuthenticated(username = "ARTEX"): void {
    purgeLegacyClientTokens();
    if (typeof window === "undefined") return;
    try {
      sessionStorage.setItem(USER_META_KEY, JSON.stringify({ username }));
    } catch {
      // Ignore storage quota / privacy mode errors.
    }
    notifyAuthChanged();
  },

  /** Backward-compatible alias for login/setup flows; ignores raw JWT value. */
  setToken(_token?: string, username = "ARTEX"): void {
    this.markAuthenticated(username);
  },

  async clearToken(): Promise<void> {
    purgeLegacyClientTokens();
    if (typeof window !== "undefined") {
      try {
        sessionStorage.removeItem(USER_META_KEY);
      } catch {
        // Ignore storage errors.
      }
      notifyAuthChanged();
    }
    if (typeof fetch !== "undefined") {
      try {
        await fetch("/api/auth/logout", {
          method: "POST",
          credentials: "include",
          keepalive: true,
        });
      } catch {
        // Ignore network errors while tearing down session.
      }
    }
  },

  async checkSession(): Promise<CurrentUser | null> {
    purgeLegacyClientTokens();
    if (process.env.NEXT_PUBLIC_MOCK === "1") {
      return buildUser("ARTEX");
    }
    try {
      const r = await fetch("/api/auth/session", { credentials: "include" });
      if (!r.ok) return null;
      const data = (await r.json()) as {
        authenticated?: boolean;
        user?: string;
        id?: string;
        role?: string;
      };
      if (!data.authenticated) return null;
      const user = buildUser(data.user ?? "ARTEX", {
        ...(data.id ? { id: data.id } : {}),
        ...(data.role ? { role: data.role } : {}),
      });
      this.markAuthenticated(user.username);
      return user;
    } catch {
      return null;
    }
  },

  getCurrentUser(): CurrentUser | null {
    purgeLegacyClientTokens();
    if (process.env.NEXT_PUBLIC_MOCK === "1") {
      return buildUser("ARTEX");
    }
    if (typeof window === "undefined") return null;
    try {
      const raw = sessionStorage.getItem(USER_META_KEY);
      if (!raw) return null;
      const parsed = JSON.parse(raw) as { username?: string };
      return buildUser(parsed.username ?? "ARTEX");
    } catch {
      return null;
    }
  },
};
