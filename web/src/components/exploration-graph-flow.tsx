"use client";
"use no memo";

import * as xyflow from "@xyflow/react";
import "@xyflow/react/dist/style.css";

import type { Edge, TaskNode } from "@/lib/types";

import { ExplorationGraphInner, XYFlowContext } from "./exploration-graph-canvas";

export default function ExplorationGraphFlow({
  nodes,
  edges,
  emptyHint,
}: {
  nodes: TaskNode[];
  edges: Edge[];
  emptyHint?: string;
}) {
  return (
    <XYFlowContext.Provider value={xyflow}>
      <xyflow.ReactFlowProvider>
        <ExplorationGraphInner nodes={nodes} edges={edges} emptyHint={emptyHint} />
      </xyflow.ReactFlowProvider>
    </XYFlowContext.Provider>
  );
}
