"use client";

import { useEffect, useState } from "react";

import { AUTH_CHANGED_EVENT, auth, type CurrentUser } from "@/lib/auth";

const FALLBACK: CurrentUser = { id: "1", name: "ARTEX", username: "ARTEX", email: "", avatar: "", role: "operator" };

export function useCurrentUser(): CurrentUser {
  const [user, setUser] = useState<CurrentUser>(FALLBACK);

  useEffect(() => {
    let disposed = false;
    const syncLocal = () => {
      const u = auth.getCurrentUser();
      if (u && !disposed) setUser(u);
    };
    syncLocal();
    if (!auth.getCurrentUser()) {
      void auth.checkSession().then((u) => {
        if (u && !disposed) setUser(u);
      });
    }
    const onAuthChanged = () => syncLocal();
    window.addEventListener(AUTH_CHANGED_EVENT, onAuthChanged);
    window.addEventListener("storage", onAuthChanged);
    return () => {
      disposed = true;
      window.removeEventListener(AUTH_CHANGED_EVENT, onAuthChanged);
      window.removeEventListener("storage", onAuthChanged);
    };
  }, []);

  return user;
}
