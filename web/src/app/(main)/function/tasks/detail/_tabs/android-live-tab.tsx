"use client";

import * as React from "react";

import { AndroidLiveConsole } from "@/components/android-live-console";

export function AndroidLiveTab({ taskId, active }: { taskId: string; active: boolean }) {
  return <AndroidLiveConsole taskId={taskId} active={active} />;
}
