"use client";

import * as React from "react";

import { ExplorationGraph } from "@/components/exploration-graph";
import { Card, CardContent } from "@/components/ui/card";
import { usePollingInterval } from "@/hooks/use-polling-interval";
import { api } from "@/lib/api";
import type { Edge, TaskNode } from "@/lib/types";

export function GraphTab({ taskId }: { taskId: string }) {
  const [nodes, setNodes] = React.useState<TaskNode[]>([]);
  const [edges, setEdges] = React.useState<Edge[]>([]);
  // 上一次图数据的签名:轮询拿到相同数据时跳过 setState,避免整图无谓重建(拖动时
  // 才不会被 20s 轮询打断而顿挫)。只取影响渲染的字段。
  const sigRef = React.useRef("");

  const prevTaskIdRef = React.useRef(taskId);
  React.useEffect(() => {
    if (prevTaskIdRef.current !== taskId) {
      prevTaskIdRef.current = taskId;
      sigRef.current = ""; // 换任务:强制下一次刷新
    }
  }, [taskId]);

  const loadGraph = React.useCallback(async () => {
    const g = await api.explorationGraph(taskId);
    const ns = g.nodes ?? [];
    const es = g.edges ?? [];
    const sig = JSON.stringify([
      ns.map((n) => [n.id, n.type, n.state, n.priority, n.payload]),
      es.map((e) => [e.src, e.dst, e.rel]),
    ]);
    if (sig === sigRef.current) return; // 无变化 → 不重建
    sigRef.current = sig;
    setNodes(ns);
    setEdges(es);
  }, [taskId]);

  usePollingInterval(loadGraph, 20000, { immediate: true });

  return (
    <Card>
      <CardContent className="p-0">
        <ExplorationGraph nodes={nodes} edges={edges} className="h-[72vh]" />
      </CardContent>
    </Card>
  );
}
