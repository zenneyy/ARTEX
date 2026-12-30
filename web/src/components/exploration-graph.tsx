"use client";
"use no memo";

import dynamic from "next/dynamic";

import type { Edge, TaskNode } from "@/lib/types";
import { cn } from "@/lib/utils";

export { relColor, relLabel } from "./exploration-graph-canvas";

const DynamicExplorationFlow = dynamic(() => import("./exploration-graph-flow"), {
  ssr: false,
  loading: () => (
    <div className="flex h-full min-h-[240px] w-full items-center justify-center bg-muted/20 text-muted-foreground text-xs">
      正在加载关系图组件…
    </div>
  ),
});

// ExplorationGraph is the shared探索图/攻击链路图 canvas — used by the task graph
// tab (full graph, polled) and the finding lineage view (origin→finding subgraph).
export function ExplorationGraph({
  nodes,
  edges,
  className,
  emptyHint,
}: {
  nodes: TaskNode[];
  edges: Edge[];
  className?: string;
  emptyHint?: string;
}) {
  return (
    <div className={cn("w-full overflow-hidden rounded-xl", className)}>
      <DynamicExplorationFlow nodes={nodes} edges={edges} emptyHint={emptyHint} />
    </div>
  );
}
