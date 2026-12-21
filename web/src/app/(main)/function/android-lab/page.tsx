"use client";

import * as React from "react";
import Link from "next/link";
import { Settings2Icon, SmartphoneIcon } from "lucide-react";

import { AndroidLiveConsole } from "@/components/android-live-console";
import { Button } from "@/components/ui/button";

export default function AndroidLabPage() {
  return (
    <div className="space-y-4 p-4 lg:p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 font-semibold text-xl">
            <SmartphoneIcon className="size-5 text-emerald-500" />
            Android 靶机实时测试与学习台（AOSP x86_64 AVD）
          </h1>
          <p className="text-muted-foreground text-sm">
            实时观摩 Agent 动态测试全过程（原理解析 + 可复制命令 + Frida + Logcat），随时切换「接管控制」登录 Play Store、保存快照或一键实操导出组件。
          </p>
        </div>
        <Button asChild size="sm" variant="outline">
          <Link href="/system/settings">
            <Settings2Icon className="mr-1.5 size-4" /> 配置宿主 AVD / 代理
          </Link>
        </Button>
      </div>

      <AndroidLiveConsole active />
    </div>
  );
}
