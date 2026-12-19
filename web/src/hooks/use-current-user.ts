"use client";

import { useEffect, useState } from "react";

import { auth, type CurrentUser } from "@/lib/auth";

const FALLBACK: CurrentUser = {
  id: "1",
  name: "COMMANDER · X10",
  username: "commander",
  email: "FREEDOM-X10",
  avatar: "",
  role: "operator",
};

export function useCurrentUser(): CurrentUser {
  const [user, setUser] = useState<CurrentUser>(FALLBACK);

  useEffect(() => {
    const u = auth.getCurrentUser();
    if (u) {
      setUser({
        ...u,
        name: u.name === "ARTEX" ? "COMMANDER · X10" : u.name,
        email: u.email || "FREEDOM-X10",
      });
    }
  }, []);

  return user;
}
